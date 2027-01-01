// Mirrors the Harness modelSelection projection. An in-flight request
// consumes only its matching selection. A newer pending choice survives.
function route(value) {
  if (!value || typeof value.provider !== 'string' || typeof value.model !== 'string') return null;
  const provider = value.provider.trim();
  const model = value.model.trim();
  if (!provider || !model) return null;
  return { provider, model,
    ...(typeof value.reasoningEffort === 'string' ? { reasoningEffort: value.reasoningEffort } : {}),
    ...(typeof value.reasoning === 'boolean' ? { reasoning: value.reasoning } : {}) };
}

export function projectModel(events) {
  let pending = null;
  let lastUsed = null;
  for (const { type, data } of events) {
    if (type === 'model/selection') {
      if (data && typeof data === 'object' && ('next' in data || 'lastUsed' in data)) {
        pending = route(data.next);
        lastUsed = route(data.lastUsed);
      } else pending = route(data);
    } else if (type === 'request/header') {
      const header = data?.header;
      lastUsed = route(header?.config);
      if (lastUsed && header?.adapterDefaults?.reasoningEffort) delete lastUsed.reasoningEffort;
      if (lastUsed && pending?.provider === lastUsed.provider && pending.model === lastUsed.model &&
          pending.reasoningEffort === lastUsed.reasoningEffort) pending = null;
    }
  }
  return { next: pending ?? lastUsed, lastUsed };
}
