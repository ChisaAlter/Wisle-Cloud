// The global endpoint is the intersection of all runtime and shared-device transports.
// Only a probed, concrete sandbox may opt in to bounded session reads.
export function cloudFeatures(readOpen = false) {
  return {
    stagedRead: true,
    readOpen,
    bots: true,
    worktrees: true,
    coldSnapshotExport: true,
    creditHold: true,
    scopedDataPlaneToken: true,
    tenantIsolation: true,
    executionSwitches: true,
  };
}

type Json = Record<string, unknown>;
function record(value: unknown): Json | undefined {
  return value && typeof value === 'object' && !Array.isArray(value) ? value as Json : undefined;
}

// A listening socket can serve the settings controller before the session
// controller and the stream gateway exist. Both drivers use the same contract.
export async function probeRuntimeHealth(
  upstreamBaseUrl: string, fetchImpl: typeof fetch, signal: AbortSignal, spaceId?: string,
): Promise<boolean> {
  try {
    const response = await fetchImpl(`${upstreamBaseUrl}/healthz`, {
      method: 'GET', signal, redirect: 'error',
    });
    if (!response.ok) {
      await response.body?.cancel();
      return false;
    }
    const state = record(await response.json());
    if (state?.ok !== true || (state.ready !== undefined && state.ready !== true)) return false;
    if (spaceId && state.spaceId !== undefined && state.spaceId !== spaceId) return false;
    if (state.readyServices === undefined) return true;
    const services = record(state.readyServices);
    return !!services && Object.keys(services).length > 0 &&
      Object.values(services).every(value => value === true);
  } catch {
    return false;
  }
}

export async function probeCatalog(
  url: string, headers: Record<string, string>, fetchImpl: typeof fetch,
): Promise<{ modelIds: string[]; defaultModelId: string; readOpen: boolean } | null> {
  const signal = AbortSignal.timeout(2500);
  const rpcId = 'wisle-catalog-probe';
  try {
    let res = await fetchImpl(url, {
      method: 'POST', headers: { ...headers, 'Content-Type': 'application/json' }, signal, redirect: 'error',
      body: JSON.stringify({ type: 'client-request', rpcId, method: 'models/catalog', payload: { args: {} } }),
    });
    if (res.status === 404 || res.status === 405) {
      await res.body?.cancel();
      res = await fetchImpl(url, { headers, signal, redirect: 'error' });
    }
    if (!res.ok) {
      await res.body?.cancel();
      return null;
    }
    const body = record(await res.json());
    if (!body || body.ok === false) return null;
    const rpc = body.type === 'server-response' ? record(body.result) : undefined;
    if (body.type === 'server-response' && (body.rpcId !== rpcId || rpc?.ok !== true)) return null;
    const catalog = record(rpc?.value ?? body.data ?? body);
    if (!catalog) return null;

    const models = new Set<string>();
    const add = (provider: unknown, model: unknown) => {
      if (typeof provider === 'string' && provider.trim() && typeof model === 'string' && model.trim()) {
        models.add(`${provider.trim()}/${model.trim()}`);
      }
    };
    if (Array.isArray(catalog.groups)) {
      for (const group of catalog.groups) {
        if (Array.isArray(group?.models)) for (const model of group.models) add(group.id, model?.id);
      }
    } else if (Array.isArray(catalog.models)) {
      for (const model of catalog.models) {
        if (model?.provider && model.model) add(model.provider, model.model);
        else if (typeof model?.id === 'string' && model.id.trim()) models.add(model.id.trim());
      }
    }
    if (!models.size) return null;
    const selected = record(catalog.default);
    const preferred = `${selected?.provider}/${selected?.model}`;
    const modelIds = Array.from(models);
    return {
      modelIds,
      defaultModelId: models.has(preferred) ? preferred : modelIds[0]!,
      readOpen: catalog.sessionReadMode === 'readOpen',
    };
  } catch {
    return null;
  }
}

/** Construct the embedded process' catalogue from the routes provisioned for that process. */
export function runnerCatalog(models: readonly { provider: string; model: string }[]): string {
  const providers = [...new Set(models.map((m) => m.provider))];
  return JSON.stringify({
    default: models[0] && { provider: models[0].provider, model: models[0].model },
    routableProviders: providers,
    groups: providers.map((id) => ({
      id, name: id,
      models: models.filter((m) => m.provider === id).map((m) => ({ id: m.model, name: m.model })),
    })),
    failures: [],
    sessionReadMode: 'legacyFollow',
  });
}
