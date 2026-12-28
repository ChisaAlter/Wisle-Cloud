/**
 * Safe Cordis `Context` Proxy access helpers for `dsh-whale` backend modules.
 *
 * Real Cordis plugin fibers receive a `Context` Proxy whose `get` trap throws
 * `cannot get property "<prop>" without inject` for any uninjected property
 * (including `.ctx`, `.dshHome`, `.agents`, `.workspaceRegistry`, `.subagents`,
 * `.approval`, `.schedule`, `.permissionPresets`, `.agentPresets`, etc.).
 *
 * These helpers never invoke a throwing Proxy `get` trap on uninjected keys:
 * - On Cordis contexts (`Symbol.for('cordis.is')` or objects exposing `.get()`),
 *   optional services are queried via `ctx.get(key)`.
 * - On plain wrapper / test objects, own or non-Cordis prototype properties are
 *   inspected via `Object.getOwnPropertyDescriptor` without tripping Proxy `get`.
 */

const CORDIS_IS_SYMBOL = Symbol.for('cordis.is');

/** @param {unknown} value */
function isObjectLike(value) {
  return Boolean(value && (typeof value === 'object' || typeof value === 'function'));
}

/**
 * Return true when `value` is a real Cordis `Context` (root or extended child).
 * Symbol properties bypass Cordis's inject guard (`isSpecialProperty`), so this
 * check never throws `without inject`.
 * @param {any} value
 * @returns {boolean}
 */
export function isCordisContext(value) {
  if (!isObjectLike(value)) return false;
  try {
    return Boolean(value[CORDIS_IS_SYMBOL]);
  } catch {
    return false;
  }
}

/** @param {any} owner @param {PropertyDescriptor} desc */
function readDescriptorValue(owner, desc) {
  if ('value' in desc) return { found: true, value: desc.value };
  if (typeof desc.get !== 'function') return { found: true, value: undefined };
  try {
    return { found: true, value: desc.get.call(owner) };
  } catch {
    return { found: false, value: undefined };
  }
}

/**
 * Read a property from a plain object (or non-Cordis prototype chain) via
 * `Object.getOwnPropertyDescriptor` so a Cordis Context Proxy's `get` trap
 * is never invoked for uninjected properties.
 * @param {any} obj
 * @param {string} key
 * @returns {{ found: boolean, value: any }}
 */
export function readOwnDescriptorProperty(obj, key) {
  if (!isObjectLike(obj) || !key) return { found: false, value: undefined };
  let cur = obj;
  for (let depth = 0; cur && cur !== Object.prototype && cur !== Function.prototype && depth < 16; depth += 1) {
    if (isCordisContext(cur)) return { found: false, value: undefined };
    let desc;
    try {
      desc = Object.getOwnPropertyDescriptor(cur, key);
    } catch {
      return { found: false, value: undefined };
    }
    if (desc) return readDescriptorValue(obj, desc);
    try {
      cur = Object.getPrototypeOf(cur);
    } catch {
      return { found: false, value: undefined };
    }
  }
  return { found: false, value: undefined };
}

/** @param {any} ctx */
function resolveCordisGetFn(ctx) {
  try {
    return typeof ctx.get === 'function' ? ctx.get : null;
  } catch {
    return null;
  }
}

/**
 * Safely read an optional service from a Cordis `Context` Proxy or plain mock
 * object without ever triggering `cannot get property "<key>" without inject`.
 * @param {any} ctx
 * @param {string} key
 * @returns {any}
 */
export function readCordisService(ctx, key) {
  if (!isObjectLike(ctx) || !key) return null;
  const getFn = resolveCordisGetFn(ctx);
  if (getFn) {
    try {
      const value = getFn.call(ctx, key);
      if (value !== undefined && value !== null) return value;
    } catch {
      return null;
    }
  }
  if (isCordisContext(ctx)) return null;
  const own = readOwnDescriptorProperty(ctx, key);
  return own.found && own.value !== undefined && own.value !== null ? own.value : null;
}

/**
 * Safely unwrap a host/runtime wrapper `{ ctx, dshHome }` or a bare Cordis
 * `Context` Proxy into `{ ctx, dshHome }` without ever reading `.ctx` or
 * `.dshHome` through a Cordis Context Proxy's `get` trap.
 * @param {any} hostOrCtx
 * @returns {{ ctx: any, dshHome: string | undefined }}
 */
export function unwrapCordisHost(hostOrCtx) {
  if (!isObjectLike(hostOrCtx)) return { ctx: null, dshHome: undefined };
  if (isCordisContext(hostOrCtx)) return { ctx: hostOrCtx, dshHome: undefined };
  const ctxProp = readOwnDescriptorProperty(hostOrCtx, 'ctx');
  const dshHomeProp = readOwnDescriptorProperty(hostOrCtx, 'dshHome');
  const dshHome = dshHomeProp.found && dshHomeProp.value !== undefined && dshHomeProp.value !== null
    ? String(dshHomeProp.value).trim()
    : undefined;
  const ctx = ctxProp.found ? (ctxProp.value ?? null) : hostOrCtx;
  return { ctx, dshHome };
}
