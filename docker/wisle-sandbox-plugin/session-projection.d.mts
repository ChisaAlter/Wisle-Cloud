type Route = { provider: string; model: string; reasoningEffort?: string; reasoning?: boolean };
export function projectModel(events: Iterable<{ type: string; data: unknown }>): {
  next: Route | null;
  lastUsed: Route | null;
};
