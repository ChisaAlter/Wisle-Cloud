import { expect, it } from 'vitest';
import { apiJson, withTempCloudServer } from './helpers.js';

it('pages a stopped session without gaps across source groups, replacements, turns and live appends', async () => {
  await withTempCloudServer({ config: { serverMode: 'self-hosted' } }, async ({ server }) => {
    const register = async (username: string) => {
      const response = await apiJson(server.baseUrl, '/api/v1/auth/register', {
        method: 'POST',
        body: { username, email: `${username}@example.com`, password: 'Password123!' },
      });
      return response.json.data;
    };
    const { user: { id }, defaultSpace: { id: spaceId } } = await register('history_owner');
    const other = await register('history_other');
    const sessions = server.ctx.services.session;
    const { sessionId } = sessions.createSession(id, spaceId, { title: 'History' });
    const append = (type: string, extra = {}) =>
      sessions.appendEvent(id, spaceId, sessionId, { type, data: {}, ...extra }).seq;
    const page = (request: Parameters<typeof sessions.getHistoryPage>[3]) =>
      sessions.getHistoryPage(id, spaceId, sessionId, request);
    const seqs = (request: Parameters<typeof sessions.getHistoryPage>[3]) =>
      page(request).events.map(event => event.seq);

    for (let index = 0; index < 130; index++) {
      append('turn/start');
      append('user/message', { surfaceOp: 'append' });
      append('assistant/chunk');
      append('assistant/message', { surfaceOp: 'append' });
      append('turn/end');
    }
    const log = sessions.getHistory(id, spaceId, sessionId);
    expect(log).toHaveLength(520);
    expect(seqs({ maxMessages: 50, turnWindow: { minMessages: 2, minTurns: 2 } }))
      .toEqual(log.slice(-8).map(row => row.seq));

    const start = append('turn/start');
    const source = append('tool/result', { surfaceOp: 'append' });
    const message = append('user/message', { surfaceOp: 'append', sourceEventSeqs: [source] });
    const replacement = append('user/message', {
      surfaceOp: { op: 'replace', startSeq: message, endSeq: message }, sourceEventSeqs: [message],
    });
    const throughSeq = append('turn/end');
    const tail = page({ maxMessages: 1 });
    expect(tail.events.map(event => event.seq)).toEqual([source, message, replacement, throughSeq]);
    expect(tail.hasMore).toBe(true);
    expect(seqs({ maxMessages: 2, afterSeq: start, throughSeq: source })).toEqual([source]);
    const snapshot = sessions.getHistory(id, spaceId, sessionId);
    append('user/message', { surfaceOp: 'append' });

    let beforeSeq: number | undefined;
    let pages = 0;
    const restored: number[] = [];
    for (;;) {
      const { events, hasMore } = page({ beforeSeq, throughSeq, maxMessages: 80 });
      const head = events[0]!.seq;
      expect(head).toBeLessThan(beforeSeq ?? Infinity);
      beforeSeq = head;
      restored.unshift(...events.map(event => event.seq));
      pages++;
      if (!hasMore) break;
    }
    expect(pages).toBe(4);
    expect(restored).toEqual(snapshot.map(event => event.seq));
    expect(() => sessions.getHistoryPage(other.user.id, spaceId, sessionId, { maxMessages: 1 })).toThrow();
    expect(() => sessions.getHistoryPage(id, spaceId, sessionId + '-missing', { maxMessages: 1 })).toThrow();
    expect(() => sessions.getHistoryPage(other.user.id, other.defaultSpace.id, sessionId, { maxMessages: 1 })).toThrow();
  });
});
