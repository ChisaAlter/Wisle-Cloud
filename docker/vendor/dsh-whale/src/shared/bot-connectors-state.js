// Pure state helpers for BotConnectorsTab:
// - One-time HMAC webhook secret extraction & cleanup lifecycle
// - Promise.allSettled RPC load reconciliation & error classification
// - Webhook delete confirmation gating

/**
 * Format an unknown rejection reason into a user-facing error message.
 * @param {unknown} reason
 * @param {string} [fallback]
 * @returns {string}
 */
export function formatConnectorError(reason, fallback = 'Request failed') {
  if (reason instanceof Error && reason.message) {
    return reason.message;
  }
  if (reason && typeof reason === 'object' && 'message' in reason && typeof reason.message === 'string' && reason.message.trim()) {
    return reason.message.trim();
  }
  const str = typeof reason === 'string' ? reason.trim() : String(reason ?? '').trim();
  return str || fallback;
}

/**
 * Extract the one-time HMAC secret returned by `bots.connectors.webhooks.create`.
 * Never reads from or writes to browser storage.
 * @param {unknown} result
 * @param {string} [fallbackName]
 * @returns {{ webhookId: string, name: string, secret: string } | null}
 */
export function extractCreatedWebhookSecret(result, fallbackName = 'Webhook') {
  if (!result || typeof result !== 'object') {
    return null;
  }
  const rec = /** @type {Record<string, any>} */ (result);
  const rawSecret = typeof rec.secret === 'string' ? rec.secret.trim() : '';
  if (!rawSecret) {
    return null;
  }
  const webhook = rec.webhook && typeof rec.webhook === 'object'
    ? /** @type {Record<string, any>} */ (rec.webhook)
    : null;
  const webhookId = typeof webhook?.id === 'string'
    ? webhook.id.trim()
    : (typeof rec.id === 'string' ? rec.id.trim() : '');
  const name = (typeof webhook?.name === 'string' && webhook.name.trim())
    || (typeof fallbackName === 'string' && fallbackName.trim())
    || 'Webhook';
  return { webhookId, name, secret: rawSecret };
}

/**
 * Determine whether the currently revealed one-time secret should be cleared.
 * @param {{ webhookId: string, name: string, secret: string } | null | undefined} current
 * @param {{ type: 'bot-switch' | 'unmount' | 'dismiss' } | { type: 'webhook-deleted', webhookId: string }} event
 * @returns {boolean}
 */
export function shouldClearRevealedSecret(current, event) {
  if (!current) {
    return false;
  }
  if (event.type === 'bot-switch' || event.type === 'unmount' || event.type === 'dismiss') {
    return true;
  }
  if (event.type === 'webhook-deleted') {
    return Boolean(current.webhookId && event.webhookId && current.webhookId === event.webhookId);
  }
  return false;
}

/**
 * Reconcile `Promise.allSettled([connectors.list, connectors.webhooks.list])`
 * into explicit data, routes, webhooks, scoped error states, and error toasts.
 *
 * @param {PromiseSettledResult<any>} connRes
 * @param {PromiseSettledResult<any>} hookRes
 * @param {string} botId
 * @returns {{
 *   data: Record<string, any> | null,
 *   hasData: boolean,
 *   routesMap: Record<string, string> | null,
 *   webhooks: Array<Record<string, any>> | null,
 *   loadError: string | null,
 *   webhooksError: string | null,
 *   toastMessages: string[],
 * }}
 */
export function reconcileConnectorsLoad(connRes, hookRes, botId) {
  /** @type {Record<string, any> | null} */
  let data = null;
  let hasData = false;
  /** @type {Record<string, string> | null} */
  let routesMap = null;
  /** @type {Array<Record<string, any>> | null} */
  let webhooks = null;
  /** @type {string | null} */
  let loadError = null;
  /** @type {string | null} */
  let webhooksError = null;
  /** @type {string[]} */
  const toastMessages = [];

  if (connRes.status === 'fulfilled') {
    if (connRes.value && typeof connRes.value === 'object') {
      const payload = connRes.value;
      data = payload;
      hasData = true;
      /** @type {Record<string, string>} */
      const nextRoutes = {};
      if (payload.routes && typeof payload.routes === 'object') {
        for (const [k, v] of Object.entries(payload.routes)) {
          if (typeof v === 'string' && v) nextRoutes[k] = v;
        }
      }
      for (const ch of Array.isArray(payload.imChannels) ? payload.imChannels : []) {
        if (typeof ch?.routeBotId === 'string' && ch.routeBotId) {
          nextRoutes[ch.kind] = ch.routeBotId;
        } else if (ch?.bound && !nextRoutes[ch.kind]) {
          nextRoutes[ch.kind] = botId;
        }
      }
      routesMap = nextRoutes;
      if (hookRes.status !== 'fulfilled' && Array.isArray(payload.webhooks)) {
        webhooks = payload.webhooks;
      }
    } else {
      loadError = 'Invalid connectors response';
      toastMessages.push(loadError);
    }
  } else {
    loadError = formatConnectorError(connRes.reason, 'Failed to load connectors');
    toastMessages.push(loadError);
  }

  if (hookRes.status === 'fulfilled') {
    const val = hookRes.value;
    const list = Array.isArray(val) ? val : (Array.isArray(val?.webhooks) ? val.webhooks : []);
    if (list.length > 0 || !hasData || !Array.isArray(data?.webhooks) || data.webhooks.length === 0) {
      webhooks = list;
    } else {
      webhooks = data.webhooks;
    }
  } else {
    webhooksError = formatConnectorError(hookRes.reason, 'Failed to load webhooks');
    if (!toastMessages.includes(webhooksError)) {
      toastMessages.push(webhooksError);
    }
  }

  return {
    data,
    hasData,
    routesMap,
    webhooks,
    loadError,
    webhooksError,
    toastMessages,
  };
}

/**
 * Pure transition helper for gating webhook deletion behind a confirmation dialog.
 * @template {{ id: string, name: string }} T
 * @param {T | null} pending
 * @param {{ type: 'request', hook: T } | { type: 'cancel' } | { type: 'confirm' } | { type: 'bot-switch' }} action
 * @returns {{ pending: T | null, executeDeleteId: string | null }}
 */
export function reduceWebhookDeleteConfirm(pending, action) {
  if (action.type === 'request') {
    return { pending: action.hook, executeDeleteId: null };
  }
  if (action.type === 'cancel' || action.type === 'bot-switch') {
    return { pending: null, executeDeleteId: null };
  }
  if (action.type === 'confirm') {
    return { pending, executeDeleteId: pending ? pending.id : null };
  }
  return { pending, executeDeleteId: null };
}
