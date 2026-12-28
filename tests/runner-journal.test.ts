import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { expect, test } from 'vitest';

const runner = await import(new URL('../docker/wisle-sandbox-plugin/runner-sessions.mjs', import.meta.url).href);
type Row = { seq: number; type: string; data: { turn?: number; content?: unknown } };
type Entry = { type: 'event'; event: Row };

test('the runner publishes durable turns once and rejects a writer behind the current journal', () => {
  const home = mkdtempSync(join(tmpdir(), 'wisle-journal-'));
  try {
    const record = { sessionId: 'ses_history', cwd: home };
    const stale = { ...record };
    runner.hydrateRecord(home, record);
    runner.hydrateRecord(home, stale);
    const read = () => runner.readStoppedSnapshot(home, record.sessionId).records.map((r: Entry) => r.event) as Row[];
    const batches: Row[][] = [];
    const disks: Row[][] = [];
    const submit = (requestId: string, text: string, target = record) => runner.applyRequest({
      home, record: target, method: 'session/prompt', uploads: new Map(),
      request: { requestId, content: [{ type: 'text', text }] },
      publish(_record: unknown, batch: Row[]) {
        batches.push(batch);
        disks.push(read());
      },
    });
    const accepted = { handled: true, value: { accepted: true } };
    expect(submit('one', 'first')).toEqual(accepted);
    expect(submit('one', 'first')).toEqual(accepted);
    expect(submit('late', 'stale', stale)).toMatchObject({ error: { code: 'session/writer-held' } });
    expect(batches).toHaveLength(1);
    expect(read()).toEqual(batches[0]);
    expect(submit('two', 'second')).toEqual(accepted);
    expect(batches).toHaveLength(2);
    expect(disks).toEqual([batches[0], batches.flat()]);
    const rows = read();
    expect(rows).toEqual(batches.flat());
    expect(rows.map(r => r.seq)).toEqual(rows.map((_, index) => index));
    expect(rows.map(r => r.type)).toEqual([
      'turn/start', 'step/start', 'system/message', 'user/message', 'step/end', 'turn/end',
      'turn/start', 'step/start', 'user/message', 'step/end', 'turn/end',
    ]);
    expect(rows.filter(r => r.type === 'turn/start').map(r => r.data.turn)).toEqual([1, 2]);
    expect(rows.filter(r => r.type === 'user/message').map(r => r.data.content)).toEqual([
      [{ type: 'text', text: 'first' }], [{ type: 'text', text: 'second' }],
    ]);
  } finally {
    rmSync(home, { recursive: true, force: true });
  }
});
