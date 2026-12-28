import { setTimeout as delay } from 'node:timers/promises';

// session/prompt accepts a queue insertion. During pre-step the agent removes
// the item before appending user/message. A shutdown in this interval ends
// the turn without publishing its input. Track identities only, never text.
export function trackPromptPublication(ctx) {
  const active = new Map();

  // Only hold positions for accepted user inputs. Other messages may have
  // been queued before the plugin attached. A null position means the model
  // has claimed this input but has not yet published its user/message.
  function observe(session, { type, data }) {
    const known = active.get(session);
    if (!known && type !== 'agent/inbox/spliced') return;
    const pending = known ?? new Map();
    if (type === 'agent/inbox/spliced') {
      const { target, start, removedCount = 0, inserted, outcome } = data;
      for (const [id, position] of pending) {
        if (position?.target !== target || position.index < start) continue;
        if (position.index >= start + removedCount) {
          position.index += inserted.length - removedCount;
        } else if (outcome === 'canceled') {
          pending.delete(id);
        } else {
          pending.set(id, null);
        }
      }
      inserted.forEach((message, offset) => {
        if (message.source.kind === 'user') pending.set(message.id, { target, index: start + offset });
      });
    } else if (type === 'user/message') {
      pending.delete(data.id);
    } else if (type === 'turn/end') {
      // An independently canceled or refused claim is terminal. Later
      // queued messages still have positions and must survive this turn.
      for (const [id, position] of pending) if (!position) pending.delete(id);
    } else return;
    if (pending.size) active.set(session, pending);
    else active.delete(session);
  }

  ctx.on?.('session/event', observe);
  ctx.on?.('session/disposed', session => active.delete(session));

  return async function prepareStop(timeoutMs = 5_000) {
    const deadline = Date.now() + timeoutMs;
    for (;;) {
      if (!active.size) {
        const persistence = ctx.get('sessionPersistence');
        if (!persistence?.flush) return false;
        await persistence.flush();
        if (!active.size) return true;
      }
      const remaining = deadline - Date.now();
      if (remaining <= 0) return false;
      await delay(Math.min(25, remaining));
    }
  };
}
