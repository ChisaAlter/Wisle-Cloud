import { expect, it, vi } from 'vitest';
import { prepareRuntimeStop, PromptAdmission } from '../src/modules/runtime/prompt-admission.js';
import { exportActiveSessionFromSandbox } from '../src/modules/runtime/session-materializer.js';

const entry = new URL('../docker/wisle-sandbox-plugin/prompt-publication.mjs', import.meta.url).href;

async function runtime() {
  const plugin = await import(entry);
  const handlers = new Map<string, (session: unknown, event?: unknown) => void>();
  const flush = vi.fn(async () => {});
  const prepare = plugin.trackPromptPublication({
    on: (type: string, run: (session: unknown, event?: unknown) => void) => handlers.set(type, run),
    get: (name: string) => name === 'sessionPersistence' ? { flush } : undefined,
  });
  function emit(session: string, type: string, data: unknown) {
    handlers.get('session/event')!(session, { type, data });
  }
  function queue(session: string, ids: string[], removedCount = 0, outcome?: string) {
    emit(session, 'agent/inbox/spliced', {
      target: 'next-turn', start: 0, removedCount, outcome,
      inserted: ids.map(id => ({ source: { kind: 'user' }, id })),
    });
  }
  return { emit, queue, prepare, flush };
}

it('waits for each claimed user message, including when the queue already appears empty', async () => {
  const { emit, queue, prepare, flush } = await runtime();
  queue('a', ['one', 'two']);
  queue('b', ['one']);
  queue('a', [], 2);
  queue('b', [], 1);
  emit('a', 'step/start', { step: 1 });
  emit('a', 'user/message', { id: 'context' });
  emit('a', 'user/message', { id: 'one' });
  emit('a', 'user/message', { id: 'two' });
  expect(await prepare(0)).toBe(false);
  expect(flush).not.toHaveBeenCalled();
  const stopped = prepare();
  emit('b', 'user/message', { id: 'one' });
  expect(await stopped).toBe(true);
  expect(flush).toHaveBeenCalledOnce();
});

it('a canceled input is never resurrected and a later enqueue during flush prevents stop', async () => {
  const { queue, emit, prepare, flush } = await runtime();
  queue('a', ['old']);
  queue('a', ['edit'], 1, 'canceled');
  emit('a', 'turn/end', {});
  expect(await prepare(0)).toBe(false);
  queue('a', [], 1, 'canceled');
  flush.mockImplementationOnce(async () => queue('b', ['new']));
  expect(await prepare(0)).toBe(false);
  queue('b', [], 1);
  emit('b', 'turn/end', { reason: { kind: 'aborted' } });
  expect(await prepare(0)).toBe(true);
});

it('keeps pending positions across reorders, mixed sources, queues and partial cancellation', async () => {
  const { emit, prepare } = await runtime();
  const user = (id: string) => ({ id, source: { kind: 'user' } });
  const other = { id: 'system', source: { kind: 'system' } };
  const splice = (start: number, inserted: ReturnType<typeof user>[], removedCount = 0, outcome?: string) =>
    emit('a', 'agent/inbox/spliced', { target: 'next-turn', start, inserted, removedCount, outcome });
  // The plugin first observes the tail of a queue that has other messages.
  splice(6, [user('a'), other, user('b')]);
  splice(6, [user('b'), user('a')], 3, 'canceled');
  splice(0, [other], 6);
  emit('a', 'agent/inbox/spliced', { target: 'next-step', start: 0, inserted: [user('step')] });
  splice(1, [], 1, 'canceled');
  emit('a', 'agent/inbox/spliced', { target: 'next-step', start: 0, inserted: [], removedCount: 1 });
  emit('a', 'user/message', { id: 'step' });
  emit('a', 'turn/end', {});
  expect(await prepare(0)).toBe(false);
  splice(1, [], 1);
  expect(await prepare(0)).toBe(false);
  emit('a', 'user/message', { id: 'a' });
  expect(await prepare(0)).toBe(true);
});

it('cannot confirm a stop in the absence of persistence', async () => {
  const plugin = await import(entry);
  const prepare = plugin.trackPromptPublication({ get: () => undefined });
  expect(await prepare(0)).toBe(false);
});

it('stopping closes prompt admission for that space, awaits the response, and reopens on failure', async () => {
  const gate = new PromptAdmission();
  const writer = gate.open('a');
  const stop = vi.fn(async () => 'stopped');
  const order: string[] = [];
  const stopping = gate.stop('a', async () => { order.push('persisted'); }, stop);
  expect(() => gate.open('a')).toThrow();
  await expect(gate.stop('a', async () => {}, stop)).rejects.toMatchObject({ status: 409 });
  gate.open('b')[Symbol.dispose]();
  expect(stop).not.toHaveBeenCalled();
  expect(order).toEqual([]);
  writer[Symbol.dispose]();
  expect(await stopping).toBe('stopped');
  expect(order).toEqual(['persisted']);
  gate.open('a')[Symbol.dispose]();
  await expect(gate.stop('a', async () => { throw new Error('busy'); }, stop)).rejects.toThrow('busy');
  gate.open('a')[Symbol.dispose]();
  expect(stop).toHaveBeenCalledOnce();
});

it('never treats an unavailable, unconfirmed or malformed flush as permission to stop', async () => {
  for (const response of [new Response('{"ok":false}'), new Response('not JSON'), new Response('', { status: 409 })]) {
    await expect(prepareRuntimeStop('http://127.0.0.1', 'a', 'token', async () => response))
      .rejects.toMatchObject({ status: 409, retryable: true });
  }
});

it('preserves the busy reason for a live export without exposing internal details', async () => {
  await expect(exportActiveSessionFromSandbox({
    upstreamBaseUrl: 'http://127.0.0.1', spaceId: 'space', sessionId: 'conversation',
    fetchImpl: async () => Response.json({ ok: false, code: 'SESSION_BUSY', error: 'private' }, { status: 409 }),
  })).rejects.toMatchObject({ status: 409, code: 'SESSION_BUSY', retryable: true,
    message: expect.not.stringContaining('private') });
});
